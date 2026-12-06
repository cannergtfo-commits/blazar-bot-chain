//! EIP-1559-style base fee (burned) plus miner tip.
//!
//! The next base fee depends only on the parent header, so wallets and bots can compute
//! the exact minimum fee for the next block with no guessing (`bbc_estimateFee`).

use bbc_types::params::ChainParams;

/// Base fee for the child of a block with `parent_base_fee` and `parent_gas_used`.
pub fn next_base_fee(params: &ChainParams, parent_base_fee: u128, parent_gas_used: u64) -> u128 {
    compute(params, parent_base_fee, parent_gas_used)
        .unwrap_or(parent_base_fee)
        .max(params.min_base_fee)
}

fn compute(params: &ChainParams, base: u128, used: u64) -> Option<u128> {
    let target = u128::from(params.block_gas_limit.checked_div(params.gas_elasticity)?);
    let used = u128::from(used);
    let denom = params.base_fee_change_denominator;
    if target == 0 || denom == 0 {
        return None;
    }
    if used == target {
        return Some(base);
    }
    if used > target {
        let delta = base
            .checked_mul(used.checked_sub(target)?)?
            .checked_div(target)?
            .checked_div(denom)?
            .max(1);
        Some(base.saturating_add(delta))
    } else {
        let delta = base
            .checked_mul(target.checked_sub(used)?)?
            .checked_div(target)?
            .checked_div(denom)?;
        Some(base.saturating_sub(delta))
    }
}

/// Effective tip per gas the miner receives, or `None` if `max_fee < base_fee`.
pub fn effective_tip(base_fee: u128, max_fee: u128, max_tip: u128) -> Option<u128> {
    max_fee.checked_sub(base_fee).map(|room| room.min(max_tip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moves_at_most_one_eighth() {
        let p = ChainParams::mainnet();
        let b = 8_000_000_000u128;
        assert_eq!(next_base_fee(&p, b, p.block_gas_limit / 2), b);
        assert_eq!(next_base_fee(&p, b, p.block_gas_limit), b + b / 8);
        assert_eq!(next_base_fee(&p, b, 0), b - b / 8);
        assert_eq!(next_base_fee(&p, p.min_base_fee, 0), p.min_base_fee);
    }

    #[test]
    fn tip_math() {
        assert_eq!(effective_tip(10, 9, 5), None);
        assert_eq!(effective_tip(10, 12, 5), Some(2));
        assert_eq!(effective_tip(10, 20, 5), Some(5));
    }
}
