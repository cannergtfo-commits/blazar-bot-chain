//! Policy-account tests and one adversarial case per threat.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use bbc_agent_testhost::Chain;

const C: Addr = [0xC4; 32];
const OWNER: Addr = [1; 32];
const AGENT: Addr = [2; 32];
const TO: Addr = [3; 32];
const EVE: Addr = [4; 32];

fn setup() -> Chain {
    let mut c = Chain::new(C);
    c.fund(OWNER, 1_000_000);
    c.fund(AGENT, 1_000);
    c.fund(TO, 0);
    c.fund(EVE, 1_000);
    c.run(OWNER, 0, &OWNER, init).unwrap();
    c.run(OWNER, 10_000, &[], deposit).unwrap();
    let mut s = AGENT.to_vec();
    s.extend(100u128.to_le_bytes());
    s.extend(250u128.to_le_bytes());
    s.extend(10u64.to_le_bytes());
    s.extend(500u64.to_le_bytes());
    s.push(0);
    c.run(OWNER, 0, &s, set_agent).unwrap();
    let mut a = AGENT.to_vec();
    a.extend(TO);
    c.run(OWNER, 0, &a, allow).unwrap();
    c
}

fn pay_args(to: Addr, amount: u128) -> Vec<u8> {
    let mut v = to.to_vec();
    v.extend(amount.to_le_bytes());
    v
}

#[test]
fn agent_pays_allowlisted() {
    let mut c = setup();
    c.run(AGENT, 0, &pay_args(TO, 40), pay).unwrap();
    assert_eq!(c.bal(&TO), 40);
}

#[test]
fn t_pa_1_per_tx_cap() {
    let mut c = setup();
    assert_eq!(
        c.run(AGENT, 0, &pay_args(TO, 101), pay),
        Err(Error::Insufficient)
    );
}

#[test]
fn t_pa_2_period_cap() {
    let mut c = setup();
    c.run(AGENT, 0, &pay_args(TO, 100), pay).unwrap();
    c.run(AGENT, 0, &pay_args(TO, 100), pay).unwrap();
    assert_eq!(
        c.run(AGENT, 0, &pay_args(TO, 100), pay),
        Err(Error::Insufficient)
    );
}

#[test]
fn t_pa_3_expired_agent() {
    let mut c = setup();
    c.m.height = 501;
    assert_eq!(
        c.run(AGENT, 0, &pay_args(TO, 10), pay),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_pa_4_not_allowlisted() {
    let mut c = setup();
    assert_eq!(
        c.run(AGENT, 0, &pay_args(EVE, 10), pay),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_pa_5_stranger_cannot_pay() {
    let mut c = setup();
    assert_eq!(c.run(EVE, 0, &pay_args(TO, 10), pay), Err(Error::NotFound));
}

#[test]
fn t_pa_6_revoked_agent() {
    let mut c = setup();
    c.run(OWNER, 0, &AGENT, revoke).unwrap();
    assert_eq!(
        c.run(AGENT, 0, &pay_args(TO, 10), pay),
        Err(Error::NotFound)
    );
}

#[test]
fn t_pa_7_agent_cannot_owner_withdraw() {
    let mut c = setup();
    assert_eq!(
        c.run(AGENT, 0, &10u128.to_le_bytes(), owner_withdraw),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_pa_8_period_spend_recorded_before_transfer() {
    let mut c = setup();
    c.run(AGENT, 0, &pay_args(TO, 100), pay).unwrap();
    let rec = Policy::decode(&c.run(OWNER, 0, &AGENT, agent_of).unwrap()).unwrap();
    assert_eq!(rec.spent, 100);
}

#[test]
fn owner_withdraws() {
    let mut c = setup();
    c.run(OWNER, 0, &1000u128.to_le_bytes(), owner_withdraw)
        .unwrap();
    assert_eq!(c.bal(&OWNER), 1_000_000 - 10_000 + 1000);
}

mod prop {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn pays_never_exceed_deposit(amts in proptest::collection::vec(1u8..80, 1..12)) {
            let mut c = setup();
            let start = c.bal(&C);
            let mut paid = 0u128;
            for a in amts {
                if c.run(AGENT, 0, &pay_args(TO, u128::from(a)), pay).is_ok() {
                    paid += u128::from(a);
                }
            }
            prop_assert_eq!(c.bal(&C) + paid, start);
            prop_assert!(paid <= 250);
        }
    }
}

fn echo_callee(h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    h.set_return(b"ok!");
    Ok(())
}

#[test]
fn pa_1_zero_caps_block_zero_value_exec() {
    let mut c = setup();
    let target: Addr = [0x99; 32];
    c.callees.insert(target, echo_callee);
    let mut s = AGENT.to_vec();
    s.extend(0u128.to_le_bytes());
    s.extend(0u128.to_le_bytes());
    s.extend(10u64.to_le_bytes());
    s.extend(500u64.to_le_bytes());
    s.push(1);
    c.run(OWNER, 0, &s, set_agent).unwrap();
    let mut ex = target.to_vec();
    ex.extend(0u128.to_le_bytes());
    ex.push(4);
    ex.extend(b"echo");
    ex.extend(0u16.to_le_bytes());
    assert_eq!(c.run(AGENT, 0, &ex, exec), Err(Error::Unauthorized));
}

#[test]
fn pa_2_revoke_clears_allowlist_and_set_agent_preserves_spent() {
    let mut c = setup();
    // Spend 100 in current window, then tighten period_cap to 120 mid-window.
    c.run(AGENT, 0, &pay_args(TO, 100), pay).unwrap();
    let mut s = AGENT.to_vec();
    s.extend(100u128.to_le_bytes());
    s.extend(120u128.to_le_bytes());
    s.extend(10u64.to_le_bytes());
    s.extend(500u64.to_le_bytes());
    s.push(0);
    c.run(OWNER, 0, &s, set_agent).unwrap();
    // 30 more exceeds 120 because 100 spent was preserved.
    assert_eq!(
        c.run(AGENT, 0, &pay_args(TO, 30), pay),
        Err(Error::Insufficient)
    );
    // 20 more succeeds (100 + 20 = 120).
    c.run(AGENT, 0, &pay_args(TO, 20), pay).unwrap();

    // Revoke and re-add with allow_any = 0: prior allowlist entry for TO must be gone.
    c.run(OWNER, 0, &AGENT, revoke).unwrap();
    c.run(OWNER, 0, &s, set_agent).unwrap();
    assert_eq!(
        c.run(AGENT, 0, &pay_args(TO, 10), pay),
        Err(Error::Unauthorized)
    );
}

#[test]
fn pa_3_owner_withdraw_token_recovers_tokens() {
    let mut c = setup();
    let tok: [u8; 32] = [0x70; 32];
    c.fund_tok(tok, C, 500);
    let mut args = tok.to_vec();
    args.extend(200u128.to_le_bytes());
    assert_eq!(
        c.run(AGENT, 0, &args, owner_withdraw_token),
        Err(Error::Unauthorized)
    );
    c.run(OWNER, 0, &args, owner_withdraw_token).unwrap();
    assert_eq!(c.tbal(&tok, &OWNER), 200);
    assert_eq!(c.tbal(&tok, &C), 300);
}

#[test]
fn pa_4_allow_rejects_zero_and_self_target() {
    let mut c = setup();
    let mut z = AGENT.to_vec();
    z.extend(c::ZERO);
    assert_eq!(c.run(OWNER, 0, &z, allow), Err(Error::InvalidArgument));
    let mut s = AGENT.to_vec();
    s.extend(C);
    assert_eq!(c.run(OWNER, 0, &s, allow), Err(Error::InvalidArgument));
}

#[test]
fn pa_5_exec_forwards_return_data() {
    let mut c = setup();
    let target: Addr = [0x99; 32];
    c.callees.insert(target, echo_callee);
    let mut a = AGENT.to_vec();
    a.extend(target);
    c.run(OWNER, 0, &a, allow).unwrap();
    let mut ex = target.to_vec();
    ex.extend(0u128.to_le_bytes());
    ex.push(4);
    ex.extend(b"echo");
    ex.extend(0u16.to_le_bytes());
    let out = c.run(AGENT, 0, &ex, exec).unwrap();
    assert_eq!(out, b"ok!");
}

#[test]
fn r2_pa_1_single_zero_cap_blocks_zero_value_exec() {
    let target: Addr = [0x99; 32];
    for (per_tx, period_cap) in [(0u128, 250u128), (100u128, 0u128)] {
        let mut c = setup();
        c.callees.insert(target, echo_callee);
        let mut s = AGENT.to_vec();
        s.extend(per_tx.to_le_bytes());
        s.extend(period_cap.to_le_bytes());
        s.extend(10u64.to_le_bytes());
        s.extend(500u64.to_le_bytes());
        s.push(1);
        c.run(OWNER, 0, &s, set_agent).unwrap();
        let mut ex = target.to_vec();
        ex.extend(0u128.to_le_bytes());
        ex.push(4);
        ex.extend(b"echo");
        ex.extend(0u16.to_le_bytes());
        assert_eq!(c.run(AGENT, 0, &ex, exec), Err(Error::Unauthorized));
    }
    // Control: both caps non-zero, zero-value exec to an allowed target succeeds.
    let mut c = setup();
    c.callees.insert(target, echo_callee);
    let mut a = AGENT.to_vec();
    a.extend(target);
    c.run(OWNER, 0, &a, allow).unwrap();
    let mut ex = target.to_vec();
    ex.extend(0u128.to_le_bytes());
    ex.push(4);
    ex.extend(b"echo");
    ex.extend(0u16.to_le_bytes());
    c.run(AGENT, 0, &ex, exec).unwrap();
}
