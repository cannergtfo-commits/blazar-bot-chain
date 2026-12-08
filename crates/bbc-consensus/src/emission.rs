//! BBC emission schedule.
//!
//! Supply policy is **decided: hard cap, no tail emission** (owner decision D1,
//! `bbc_types::params::EMISSION_POLICY`). The tail branch below exists only for the
//! documented, disabled alternative and is covered by tests so it cannot rot silently.
//!
//! `reward(h) = max(initial_reward >> floor((h - 1) / halving_interval), tail_emission)` for
//! `h >= 1`, scaled by `h / slow_start_blocks` while `h < slow_start_blocks`; genesis
//! (h = 0) mints nothing (no premine). With the proposed parameters (2.5 BBC,
//! 4,200,000-block eras, 30 s blocks => ~4 years per era, 86,400-block slow start)
//! total issuance converges to about 20.89 M BBC when `tail_emission == 0` (the slow
//! start permanently forgoes ~108,000 BBC rather than handing it to the earliest miners).

use bbc_types::params::ChainParams;

/// Block subsidy at `height` in base units (fees are added separately).
pub fn block_reward(params: &ChainParams, height: u64) -> u128 {
    if height == 0 {
        return 0;
    }
    let era = height
        .checked_sub(1)
        .and_then(|h| h.checked_div(params.halving_interval))
        .unwrap_or(u64::MAX);
    let halved = if era >= 128 {
        0
    } else {
        params.initial_reward >> era
    };
    let full = halved.max(params.tail_emission);
    if height < params.slow_start_blocks {
        // full * h / slow_start, computed without overflow (full <= 2.5e18, h < 2^64).
        return full
            .checked_mul(u128::from(height))
            .and_then(|v| v.checked_div(u128::from(params.slow_start_blocks)))
            .unwrap_or(0);
    }
    full
}

/// Total subsidy issued in blocks `1..=height` (closed form per era; no loop over blocks).
pub fn total_issued(params: &ChainParams, height: u64) -> Option<u128> {
    let interval = params.halving_interval;
    if interval == 0 {
        return None;
    }
    let mut total: u128 = 0;
    let mut start: u64 = 1;
    // slow-start blocks summed one by one (bounded: at most `slow_start_blocks`)
    while start <= height && start < params.slow_start_blocks {
        total = total.checked_add(block_reward(params, start))?;
        start = start.checked_add(1)?;
    }
    while start <= height {
        let era = start.checked_sub(1)?.checked_div(interval)?;
        let era_end = era.checked_add(1)?.saturating_mul(interval).min(height);
        let blocks = u128::from(era_end.checked_sub(start)?.checked_add(1)?);
        let r = block_reward(params, start);
        if r == 0 {
            break;
        }
        let halved_below_tail = params.tail_emission > 0
            && (era >= 128 || (params.initial_reward >> era) <= params.tail_emission);
        if halved_below_tail {
            // Every later block pays exactly the tail: close the sum in one step.
            let rest = u128::from(height.checked_sub(start)?.checked_add(1)?);
            total = total.checked_add(r.checked_mul(rest)?)?;
            break;
        }
        total = total.checked_add(r.checked_mul(blocks)?)?;
        start = match era_end.checked_add(1) {
            Some(s) => s,
            None => break,
        };
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_types::BASE_UNITS_PER_BBC;

    #[test]
    fn no_premine_and_halvings() {
        let p = ChainParams::mainnet();
        assert_eq!(block_reward(&p, 0), 0);
        assert_eq!(
            block_reward(&p, p.slow_start_blocks),
            2_500_000_000_000_000_000
        );
        assert_eq!(block_reward(&p, 4_200_000), 2_500_000_000_000_000_000);
        assert_eq!(block_reward(&p, 4_200_001), 1_250_000_000_000_000_000);
    }

    #[test]
    fn slow_start_ramps_linearly() {
        let p = ChainParams::mainnet();
        let full = 2_500_000_000_000_000_000u128;
        assert_eq!(block_reward(&p, 1), full / 86_400);
        assert_eq!(block_reward(&p, 43_200), full / 2);
        assert!(block_reward(&p, 86_399) < full);
        for h in [1u64, 100, 50_000, 86_399] {
            assert!(block_reward(&p, h) <= block_reward(&p, h + 1));
        }
    }

    #[test]
    fn supply_cap_under_21m() {
        let p = ChainParams::mainnet();
        let total = total_issued(&p, u64::MAX).unwrap();
        let cap = 21_000_000 * BASE_UNITS_PER_BBC;
        assert!(total <= cap);
        // slow start forgoes ~ (86_400 / 2) * 2.5 = 108,000 BBC
        let forgone = cap - total;
        assert!(forgone > 107_990 * BASE_UNITS_PER_BBC && forgone < 108_010 * BASE_UNITS_PER_BBC);
        // without slow start: within 1 BBC of 21M
        let mut q = p.clone();
        q.slow_start_blocks = 0;
        let t2 = total_issued(&q, u64::MAX).unwrap();
        assert!(t2 <= cap && t2 > cap - BASE_UNITS_PER_BBC);
    }

    #[test]
    fn total_matches_blockwise_sum_on_prefix() {
        let mut p = ChainParams::mainnet();
        p.slow_start_blocks = 50;
        p.halving_interval = 100;
        let mut sum = 0u128;
        for h in 1..=1_000u64 {
            sum += block_reward(&p, h);
            assert_eq!(total_issued(&p, h).unwrap(), sum, "height {h}");
        }
    }

    #[test]
    fn tail_emission_floor_disabled_alternative() {
        let mut p = ChainParams::mainnet();
        p.tail_emission = bbc_types::params::TAIL_0_1_BBC.tail_per_block();
        assert_eq!(block_reward(&p, 4_200_000 * 10), BASE_UNITS_PER_BBC / 10);
        // total_issued terminates and is exact with a tail (closed form, no 10^12 loop).
        let h = 4_200_000u64 * 6 + 12_345;
        let t = total_issued(&p, h).unwrap();
        let t_prev = total_issued(&p, h - 1).unwrap();
        assert_eq!(t - t_prev, block_reward(&p, h));
        assert!(total_issued(&p, u64::MAX).is_some());
    }

    #[test]
    fn decided_policy_hard_cap_issuance() {
        let p = ChainParams::mainnet();
        assert_eq!(p.tail_emission, 0);
        let total = total_issued(&p, u64::MAX).unwrap();
        assert!(total <= bbc_types::params::SUPPLY_CAP);
        // After era 127 nothing is ever minted again.
        assert_eq!(block_reward(&p, 4_200_000 * 200), 0);
    }

    /// Beta-mainnet economic profile (docs/BETA-MAINNET-CHECKLIST.md): no premine
    /// (genesis refuses mainnet allocations, `bbc_runtime` tests), ~21M cap, no tail,
    /// nothing burned (base fee 50/50 miner pool / vault; tips to the miner).
    #[test]
    fn beta_mainnet_profile_constants() {
        use bbc_types::params::{EMISSION_POLICY, EmissionPolicy, SUPPLY_CAP};
        let p = ChainParams::mainnet();
        assert_eq!(EMISSION_POLICY, EmissionPolicy::HardCap);
        assert_eq!(p.tail_emission, 0);
        assert_eq!(p.initial_reward, BASE_UNITS_PER_BBC * 5 / 2);
        assert_eq!(p.halving_interval, 4_200_000);
        assert_eq!(p.slow_start_blocks, 86_400);
        assert_eq!(p.target_block_time_secs, 30);
        assert_eq!(p.coinbase_maturity, 120);
        // 2.5 × 4.2M × 2 = 21M; only the 30-day slow-start ramp (~108k BBC) is never minted.
        let total = total_issued(&p, u64::MAX).unwrap();
        assert!(total <= SUPPLY_CAP);
        let missing = SUPPLY_CAP - total;
        assert!(
            missing > 107_000 * BASE_UNITS_PER_BBC && missing < 109_000 * BASE_UNITS_PER_BBC,
            "{missing}"
        );
        // Nothing burned: the whole base fee is split, the odd unit to the vault.
        let s = crate::fees::split_base_fee(1_000_000_001);
        assert_eq!((s.miner, s.vault), (500_000_000, 500_000_001));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]
        // After the slow start the subsidy never increases, and never exceeds 2.5 BBC.
        #[test]
        fn reward_non_increasing_after_slow_start(h in 86_400u64..u64::MAX - 1) {
            let p = ChainParams::mainnet();
            proptest::prop_assert!(block_reward(&p, h + 1) <= block_reward(&p, h));
            proptest::prop_assert!(block_reward(&p, h) <= p.initial_reward);
        }

        // Issued supply is monotone in height and always under the hard cap.
        #[test]
        fn issued_monotone_and_capped(a in 0u64..u64::MAX, b in 0u64..u64::MAX) {
            let p = ChainParams::mainnet();
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            let tl = total_issued(&p, lo).unwrap();
            let th = total_issued(&p, hi).unwrap();
            proptest::prop_assert!(tl <= th);
            proptest::prop_assert!(th <= bbc_types::params::SUPPLY_CAP);
        }

        // Closed form equals the block-by-block sum on small random schedules.
        #[test]
        fn closed_form_matches_blockwise(slow in 0u64..40, interval in 1u64..60, tail in 0u128..3, h in 0u64..600) {
            let mut p = ChainParams::mainnet();
            p.slow_start_blocks = slow;
            p.halving_interval = interval;
            p.initial_reward = 1_000;
            p.tail_emission = tail;
            let sum: u128 = (1..=h).map(|i| block_reward(&p, i)).sum();
            proptest::prop_assert_eq!(total_issued(&p, h).unwrap(), sum);
        }
    }
}
