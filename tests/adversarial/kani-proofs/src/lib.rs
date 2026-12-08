//! Kani bounded proofs (pre-beta audit @ e6f8064). Run: `cargo kani` in this directory.
//! Plain `cargo test` runs the same properties on a few concrete inputs.
#![allow(clippy::arithmetic_side_effects)]

use bbc_consensus::miner_pool::pool_release;
use bbc_consensus::{block_reward, split_base_fee};
use bbc_types::params::{ChainParams, INITIAL_REWARD};

/// 50/50 split: exact, odd unit to the vault, miner = floor(total / 2).
pub fn split_ok(total: u128) -> bool {
    let s = split_base_fee(total);
    s.miner.checked_add(s.vault) == Some(total) && s.vault >= s.miner && s.vault - s.miner <= 1
}

/// Pool release never exceeds the pool and drains a dust pool in one block.
pub fn release_ok(pool: u128, k: u64) -> bool {
    match pool_release(pool, k) {
        None => k == 0,
        Some(r) => k != 0 && r <= pool && (pool >= u128::from(k) || r == pool),
    }
}

/// Subsidy is bounded by the era-0 reward and non-increasing after the slow start.
pub fn reward_ok(p: &ChainParams, h: u64) -> bool {
    let r = block_reward(p, h);
    if r > INITIAL_REWARD {
        return false;
    }
    if h >= p.slow_start_blocks && h < u64::MAX {
        return block_reward(p, h + 1) <= r;
    }
    if h > 0 && h < p.slow_start_blocks {
        return block_reward(p, h - 1) <= r;
    }
    true
}

/// ASERT: any result is within [1, pow_limit] (None only on overflow/invalid input).
pub fn asert_ok(time_diff: i128, height_diff: i128) -> bool {
    let p = ChainParams::mainnet();
    match bbc_consensus::asert_raw(
        p.pow_limit,
        time_diff,
        height_diff,
        p.target_block_time_secs,
        p.asert_half_life_secs,
        p.pow_limit,
    ) {
        Some(t) => !t.is_zero() && t <= p.pow_limit,
        None => height_diff < 0,
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn asert_target_in_range_bounded() {
        let t: i64 = kani::any();
        let h: u32 = kani::any();
        kani::assume(t > -(1i64 << 31) && t < (1i64 << 31));
        assert!(asert_ok(i128::from(t), i128::from(h)));
    }

    #[kani::proof]
    fn split_base_fee_exact() {
        let t: u128 = kani::any();
        assert!(split_ok(t));
    }

    #[kani::proof]
    fn pool_release_bounded() {
        let pool: u128 = kani::any();
        let k: u64 = kani::any();
        assert!(release_ok(pool, k));
    }

    #[kani::proof]
    fn block_reward_bounded_mainnet() {
        let h: u64 = kani::any();
        assert!(reward_ok(&ChainParams::mainnet(), h));
    }

    #[kani::proof]
    fn block_reward_bounded_testnet() {
        let h: u64 = kani::any();
        assert!(reward_ok(&ChainParams::testnet(), h));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concrete() {
        for t in [0u128, 1, 2, 3, u128::MAX, u128::MAX - 1] {
            assert!(split_ok(t));
        }
        for (p, k) in [
            (0u128, 1u64),
            (5, 2880),
            (10_000, 2880),
            (u128::MAX, 1),
            (7, 0),
        ] {
            assert!(release_ok(p, k));
        }
        let m = ChainParams::mainnet();
        for h in [0u64, 1, 86_399, 86_400, 4_200_000, 4_200_001, u64::MAX] {
            assert!(reward_ok(&m, h));
        }
        for (t, h) in [
            (0i128, 0i128),
            (-(1 << 30), 0),
            (1 << 30, 1 << 31),
            (30, 1),
            (-1, 5_000_000),
        ] {
            assert!(asert_ok(t, h));
        }
    }
}
