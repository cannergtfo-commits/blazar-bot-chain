//! BBC emission schedule.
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
        total = total.checked_add(block_reward(params, start).checked_mul(blocks)?)?;
        if block_reward(params, start) == 0 {
            break;
        }
        start = era_end.checked_add(1)?;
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
    fn tail_emission_floor() {
        let mut p = ChainParams::mainnet();
        p.tail_emission = BASE_UNITS_PER_BBC / 10;
        assert_eq!(block_reward(&p, 4_200_000 * 10), BASE_UNITS_PER_BBC / 10);
    }
}
