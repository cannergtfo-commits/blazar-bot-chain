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
const B: u128 = MIN_BOUNTY;

fn ok_target(h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    h.set_return(&[1]);
    Ok(())
}
fn fail_target(_h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    Err(bbc_contract_sdk::Error::InvalidState)
}
fn oog_target(_h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    Err(bbc_contract_sdk::Error::Host(
        bbc_contract_sdk::abi::status::OUT_OF_GAS,
    ))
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
    c.fund(OWNER, 1_000 * B);
    c.fund(KEEPER, 10 * B);
    c.fund(EVE, 10 * B);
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
    let id = register_job(&mut c, 100, 200, 2 * B);
    c.run(KEEPER, 0, &id, execute).unwrap();
    assert_eq!(c.bal(&KEEPER), 12 * B);
    assert_eq!(c.bal(&C), 0);
}

#[test]
fn t_kp_1_double_execute_not_found() {
    let mut c = setup();
    let id = register_job(&mut c, 100, 200, 2 * B);
    c.run(KEEPER, 0, &id, execute).unwrap();
    assert_eq!(c.run(KEEPER, 0, &id, execute), Err(Error::NotFound));
}

#[test]
fn t_kp_2_execute_before_due() {
    let mut c = setup();
    let id = register_job(&mut c, 150, 200, 2 * B);
    assert_eq!(c.run(KEEPER, 0, &id, execute), Err(Error::InvalidState));
}

#[test]
fn t_kp_3_cancel_after_due_refused() {
    let mut c = setup();
    let id = register_job(&mut c, 100, 200, 2 * B);
    assert_eq!(c.run(OWNER, 0, &id, cancel), Err(Error::InvalidState));
}

#[test]
fn t_kp_4_reverting_target_splits_bounty_and_blocks_reexecute() {
    let mut c = setup();
    c.callees.insert(TARGET, fail_target);
    let id = register_job(&mut c, 100, 200, 2 * B);
    c.run(KEEPER, 0, &id, execute).unwrap();
    assert_eq!(c.bal(&KEEPER), 11 * B);
    assert_eq!(c.bal(&OWNER), 999 * B);
    assert_eq!(c.bal(&C), 0);
    assert_eq!(c.run(KEEPER, 0, &id, execute), Err(Error::InvalidState));
    assert_eq!(c.run(EVE, 0, &id, execute), Err(Error::InvalidState));
}

#[test]
fn t_kp_9_only_owner_reschedules_failed_job() {
    let mut c = setup();
    c.callees.insert(TARGET, fail_target);
    let id = register_job(&mut c, 100, 200, 2 * B);
    c.run(KEEPER, 0, &id, execute).unwrap();
    let mut args = id.to_vec();
    args.extend(120u64.to_le_bytes());
    args.extend(180u64.to_le_bytes());
    assert_eq!(
        c.run(EVE, 3 * B, &args, reschedule),
        Err(Error::Unauthorized)
    );
    c.callees.insert(TARGET, ok_target);
    c.run(OWNER, 3 * B, &args, reschedule).unwrap();
    c.m.height = 120;
    c.run(KEEPER, 0, &id, execute).unwrap();
    assert_eq!(c.bal(&KEEPER), 10 * B + B + 3 * B);
}

#[test]
fn t_kp_10_list_due_skips_failed_and_future_jobs() {
    let mut c = setup();
    let future = register_job(&mut c, 150, 200, B);
    let due = register_job(&mut c, 100, 200, B);
    let listed = c.run(EVE, 0, &[8], list_due).unwrap();
    assert_eq!(listed.first().copied(), Some(1));
    assert_eq!(listed.get(1..33), Some(due.as_slice()));
    c.callees.insert(TARGET, fail_target);
    c.run(KEEPER, 0, &due, execute).unwrap();
    let listed = c.run(EVE, 0, &[8], list_due).unwrap();
    assert_eq!(listed.first().copied(), Some(0));
    let _ = future;
}

#[test]
fn t_kp_5_cancel_after_execute_not_found() {
    let mut c = setup();
    let id = register_job(&mut c, 100, 200, 2 * B);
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
    assert_eq!(c.run(OWNER, B, &v, register), Err(Error::InvalidArgument));
}

#[test]
fn t_kp_7_zero_target_refused() {
    let mut c = setup();
    let mut v = reg_args(100, 200, false);
    v[..32].copy_from_slice(&c::ZERO);
    assert_eq!(c.run(OWNER, B, &v, register), Err(Error::InvalidArgument));
}

#[test]
fn t_kp_8_condition_not_met() {
    let mut c = setup();
    c.callees.insert(COND, cond_no);
    let id: [u8; 32] = c
        .run(OWNER, 2 * B, &reg_args(100, 200, true), register)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(c.run(KEEPER, 0, &id, execute), Err(Error::InvalidState));
    assert_eq!(c.bal(&C), 2 * B);
}

#[test]
fn cancel_before_due_refunds() {
    let mut c = setup();
    let id = register_job(&mut c, 150, 200, B);
    c.run(OWNER, 0, &id, cancel).unwrap();
    assert_eq!(c.bal(&OWNER), 1_000 * B);
}

#[test]
fn kp_1_min_bounty_and_more_than_64_jobs_allowed() {
    let mut c = setup();
    assert_eq!(
        c.run(OWNER, 1, &reg_args(150, 200, false), register),
        Err(Error::InvalidArgument)
    );
    // Register 65 live jobs: must not DoS.
    let mut last_id = [0u8; 32];
    for _ in 0..65 {
        last_id = register_job(&mut c, 100, 200, B);
    }
    // The 65th job executes normally even though the on-chain index is capped at 64.
    c.run(KEEPER, 0, &last_id, execute).unwrap();
    assert_eq!(c.bal(&KEEPER), 11 * B);
}

#[test]
fn kp_1_expired_slot_evicted_on_register() {
    let mut c = setup();
    for _ in 0..64 {
        register_job(&mut c, 100, 150, B);
    }
    // Advance past expiry of all 64 jobs; new registration evicts an expired slot.
    c.m.height = 160;
    let fresh = register_job(&mut c, 160, 260, B);
    let listed = c.run(EVE, 0, &[8], list_due).unwrap();
    assert_eq!(listed.first().copied(), Some(1));
    assert_eq!(listed.get(1..33), Some(fresh.as_slice()));
}

#[test]
fn kp_2_gas_starvation_and_oog_revert_without_paying_keeper() {
    let mut c = setup();
    let id = register_job(&mut c, 100, 200, 2 * B);
    // Low gas_left must fail with Insufficient and pay 0.
    c.gas = Some(CALL_GAS + GAS_RESERVE - 1);
    assert_eq!(c.run(KEEPER, 0, &id, execute), Err(Error::Insufficient));
    assert_eq!(c.bal(&KEEPER), 10 * B);
    // OUT_OF_GAS from target must revert execute and pay 0.
    c.gas = None;
    c.callees.insert(TARGET, oog_target);
    assert_eq!(
        c.run(KEEPER, 0, &id, execute),
        Err(Error::Host(bbc_contract_sdk::abi::status::OUT_OF_GAS))
    );
    assert_eq!(c.bal(&KEEPER), 10 * B);
    assert_eq!(c.bal(&C), 2 * B);
}

#[test]
fn kp_3_max_sized_args_and_cond_args_fit() {
    let mut c = setup();
    let mut v = Vec::new();
    v.extend(TARGET);
    v.extend(100u64.to_le_bytes());
    v.extend(200u64.to_le_bytes());
    v.push(MAX_ENTRY as u8);
    v.extend(vec![b'a'; MAX_ENTRY]);
    v.extend((MAX_ARGS as u16).to_le_bytes());
    v.extend(vec![0x11u8; MAX_ARGS]);
    v.extend(COND);
    v.push(MAX_ENTRY as u8);
    v.extend(vec![b'b'; MAX_ENTRY]);
    v.extend((MAX_ARGS as u16).to_le_bytes());
    v.extend(vec![0x22u8; MAX_ARGS]);
    let id: [u8; 32] = c.run(OWNER, B, &v, register).unwrap().try_into().unwrap();
    c.run(KEEPER, 0, &id, execute).unwrap();
    assert_eq!(c.bal(&KEEPER), 11 * B);
}

#[test]
fn kp_5_owner_can_cancel_failed_job_before_expiry() {
    let mut c = setup();
    c.callees.insert(TARGET, fail_target);
    let id = register_job(&mut c, 100, 500, 2 * B);
    c.run(KEEPER, 0, &id, execute).unwrap();
    // Still before expiry (height 100 < 500), owner can cancel ST_FAILED to reclaim storage.
    c.run(OWNER, 0, &id, cancel).unwrap();
    assert_eq!(c.run(EVE, 0, &id, get), Err(Error::NotFound));
}

mod prop {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn bounty_conserved(bounty in 1u16..80, do_cancel in any::<bool>()) {
            let mut c = setup();
            let b = u128::from(bounty) * B;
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
