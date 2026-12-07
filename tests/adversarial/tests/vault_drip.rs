//! Re-check ca0fc54 (R-FE-L1): vault carry streaming. Conservation with empty blocks and
//! the T4 requirement that `credit` is called once for every block.

use bbc_consensus::vault::{
    CARRY_DRIP_BLOCKS, MIN_STAKE, VaultAcc, acc_precision, entitlement_scaled, pending,
};
use bbc_types::U256;
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum Ev {
    Credit(u128),
    Empty(u16), // n empty blocks (credit(0) each)
    Stake(usize, u128),
    Unstake(usize, u128),
    Claim(usize),
}

fn ev() -> impl Strategy<Value = Ev> {
    prop_oneof![
        (0u128..(1u128 << 90)).prop_map(Ev::Credit),
        (1u16..4000).prop_map(Ev::Empty),
        (0usize..4, MIN_STAKE..(1u128 << 84)).prop_map(|(i, a)| Ev::Stake(i, a)),
        (0usize..4, 1u128..(1u128 << 84)).prop_map(|(i, a)| Ev::Unstake(i, a)),
        (0usize..4).prop_map(Ev::Claim),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// Same reference model as the builder's, plus long runs of empty blocks (the drip runs
    /// on every call): paid + still-claimable never exceeds inflow minus carry, exactly.
    #[test]
    fn drip_conserves_with_empty_blocks(events in proptest::collection::vec(ev(), 1..60)) {
        let mut v = VaultAcc::default();
        let mut stake = [0u128; 4];
        let mut debt = [U256::ZERO; 4];
        let mut owed = [0u128; 4];
        let mut paid: u128 = 0;
        for e in events {
            match e {
                Ev::Credit(x) => v.credit(x).unwrap(),
                Ev::Empty(n) => for _ in 0..n { v.credit(0).unwrap() },
                Ev::Stake(i, a) | Ev::Unstake(i, a) => {
                    owed[i] += pending(stake[i], v.acc_per_share, debt[i]).unwrap();
                    let new = if matches!(e, Ev::Stake(..)) { stake[i] + a } else { stake[i].saturating_sub(a) };
                    v.total_effective = v.total_effective - stake[i] + new;
                    stake[i] = new;
                    debt[i] = entitlement_scaled(stake[i], v.acc_per_share).unwrap();
                }
                Ev::Claim(i) => {
                    paid += owed[i] + pending(stake[i], v.acc_per_share, debt[i]).unwrap();
                    owed[i] = 0;
                    debt[i] = entitlement_scaled(stake[i], v.acc_per_share).unwrap();
                }
            }
            let unclaimed: u128 = (0..4).map(|i| owed[i] + pending(stake[i], v.acc_per_share, debt[i]).unwrap()).sum();
            let lhs = U256::from(paid + unclaimed) * acc_precision();
            let rhs = U256::from(v.total_in) * acc_precision() - v.carry_scaled;
            prop_assert!(lhs <= rhs);
        }
    }

    /// Nothing is stranded in the long run: after enough empty blocks the carry that
    /// belongs to effective stakers has (almost) all been paid out (drip is exponential).
    #[test]
    fn carry_drains_to_stakers(pile in 1_000_000u128..(1u128 << 90), stake in MIN_STAKE..(1u128 << 90)) {
        let mut v = VaultAcc::default();
        v.credit(pile).unwrap();
        v.total_effective = stake;
        for _ in 0..(12 * CARRY_DRIP_BLOCKS) { v.credit(0).unwrap(); }
        let got = pending(stake, v.acc_per_share, U256::ZERO).unwrap();
        // (1 - 1/2880)^(12*2880) = e^-12 ~ 6e-6 remains.
        prop_assert!(got >= pile - pile / 100_000 - 2);
        prop_assert!(got <= pile);
    }
}

/// T4 requirement, pinned as a test: the drip is per *call*, not per height, so skipping
/// `credit(0)` on empty blocks changes consensus state. Two nodes that differ on this fork.
#[test]
fn skipping_empty_block_credits_changes_state() {
    let mut every_block = VaultAcc::default();
    let mut only_when_fees = VaultAcc::default();
    for v in [&mut every_block, &mut only_when_fees] {
        v.credit(5_000_000_000).unwrap(); // piled while nothing staked
        v.total_effective = MIN_STAKE;
    }
    for h in 0..1_000u32 {
        let inflow = if h % 10 == 0 { 1_000 } else { 0 };
        every_block.credit(inflow).unwrap();
        if inflow > 0 {
            only_when_fees.credit(inflow).unwrap();
        }
    }
    assert_ne!(
        every_block, only_when_fees,
        "drip depends on how many times credit is called"
    );
    assert!(every_block.acc_per_share > only_when_fees.acc_per_share);
}
