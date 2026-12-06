//! Fork choice: the valid chain with the most cumulative work wins.
//!
//! Ties keep the chain we already have (first-seen). SPEC.md section 4.6 discusses
//! uniform-random tie-breaking as a selfish-mining mitigation; that is an open item for
//! track T2 to evaluate on testnet.

use bbc_types::U256;

/// Summary of a chain tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TipInfo {
    /// Sum of `work_from_target` over all blocks.
    pub cumulative_work: U256,
    /// Height.
    pub height: u64,
}

/// Should we switch from `current` to `candidate`?
pub fn should_reorg(current: &TipInfo, candidate: &TipInfo) -> bool {
    candidate.cumulative_work > current.cumulative_work
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn more_work_wins_ties_keep_current() {
        let a = TipInfo {
            cumulative_work: U256::from(10u8),
            height: 5,
        };
        let b = TipInfo {
            cumulative_work: U256::from(11u8),
            height: 4,
        };
        assert!(should_reorg(&a, &b)); // fewer blocks but more work wins
        assert!(!should_reorg(&a, &a));
    }
}
