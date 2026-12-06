//! Coinbase and block fee accounting (pure, no state access).
//!
//! Money flows in one block:
//! * **Subsidy** (`block_reward`): the only way new BBC is created.
//! * **Base fees** (`Σ gas_used · base_fee`): paid by senders. 50% (rounded down) to the
//!   miner, the remainder to the native holder-staking vault ([`crate::vault`]). Nothing
//!   is burned.
//! * **Tips**: 100% to the miner.
//!
//! The miner may claim *less* than its maximum (for example when the dust floor makes an
//! exact split impossible). Unclaimed **fees** are routed to the vault, so fees can never
//! disappear; unclaimed **subsidy** is simply not minted. Hence:
//!
//! * `coinbase_paid + vault_inflow == minted + base_fees + tips` (conservation), and
//! * `supply_after - supply_before == minted <= subsidy` (fees never change supply).

use crate::emission::block_reward;
use crate::fees::split_base_fee;
use bbc_types::params::ChainParams;
use bbc_types::{Address, BASE_UNITS_PER_BBC};

/// Most outputs one coinbase may have (decentralised-pool payouts, SPEC §9.3).
pub const MAX_COINBASE_OUTPUTS: usize = 1_024;
/// Smallest coinbase output: 0.0001 BBC.
pub const COINBASE_DUST_FLOOR: u128 = BASE_UNITS_PER_BBC / 10_000;

/// Fees collected by the block's transactions, as computed by execution (T4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockFees {
    /// `Σ gas_used_i · base_fee` over the block's transactions.
    pub base_fees: u128,
    /// `Σ gas_used_i · effective_tip_i`.
    pub tips: u128,
}

/// Result of a valid coinbase: what was minted and where every unit went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoinbaseSettlement {
    /// New BBC created by this block (`<= subsidy`).
    pub minted: u128,
    /// Total of all coinbase outputs.
    pub paid_to_outputs: u128,
    /// Credited to the staking vault (its base-fee half plus any unclaimed fees).
    pub vault_inflow: u128,
    /// Subsidy the miner did not claim (never minted).
    pub subsidy_forgone: u128,
}

/// Coinbase rejection reasons.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CoinbaseError {
    /// More than [`MAX_COINBASE_OUTPUTS`] outputs.
    #[error("too many coinbase outputs")]
    TooManyOutputs,
    /// An output below [`COINBASE_DUST_FLOOR`].
    #[error("coinbase output below dust floor")]
    Dust,
    /// Outputs exceed subsidy + miner fee share + tips.
    #[error("coinbase pays more than allowed")]
    Overpay,
    /// Arithmetic overflow (impossible with valid fee totals; fail closed).
    #[error("coinbase arithmetic overflow")]
    Overflow,
}

/// Maximum the coinbase may pay at `height`: subsidy + miner base-fee share + tips.
pub fn max_coinbase(params: &ChainParams, height: u64, fees: &BlockFees) -> Option<u128> {
    block_reward(params, height)
        .checked_add(split_base_fee(fees.base_fees).miner)?
        .checked_add(fees.tips)
}

/// Validate coinbase outputs and settle the block's money flows.
pub fn settle_coinbase(
    params: &ChainParams,
    height: u64,
    outputs: &[(Address, u128)],
    fees: &BlockFees,
) -> Result<CoinbaseSettlement, CoinbaseError> {
    if outputs.len() > MAX_COINBASE_OUTPUTS {
        return Err(CoinbaseError::TooManyOutputs);
    }
    let mut paid: u128 = 0;
    for (_, v) in outputs {
        if *v < COINBASE_DUST_FLOOR {
            return Err(CoinbaseError::Dust);
        }
        paid = paid.checked_add(*v).ok_or(CoinbaseError::Overflow)?;
    }
    let subsidy = block_reward(params, height);
    let split = split_base_fee(fees.base_fees);
    let miner_fees = split
        .miner
        .checked_add(fees.tips)
        .ok_or(CoinbaseError::Overflow)?;
    let max = subsidy
        .checked_add(miner_fees)
        .ok_or(CoinbaseError::Overflow)?;
    if paid > max {
        return Err(CoinbaseError::Overpay);
    }
    // The miner is paid fees first, then subsidy; whatever fee part is unclaimed goes to
    // the vault, whatever subsidy part is unclaimed is not minted.
    let fees_paid = paid.min(miner_fees);
    let fees_unclaimed = miner_fees.saturating_sub(fees_paid);
    let minted = paid.saturating_sub(fees_paid);
    let subsidy_forgone = subsidy.saturating_sub(minted);
    let vault_inflow = split
        .vault
        .checked_add(fees_unclaimed)
        .ok_or(CoinbaseError::Overflow)?;
    Ok(CoinbaseSettlement {
        minted,
        paid_to_outputs: paid,
        vault_inflow,
        subsidy_forgone,
    })
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::manual_checked_ops)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn addr(i: u8) -> Address {
        Address([i; 32])
    }

    #[test]
    fn full_claim_and_limits() {
        let p = ChainParams::mainnet();
        let h = 100_000;
        let fees = BlockFees {
            base_fees: 1_000_000_000_000_000_001,
            tips: 5 * COINBASE_DUST_FLOOR,
        };
        let max = max_coinbase(&p, h, &fees).unwrap();
        let s = settle_coinbase(&p, h, &[(addr(1), max)], &fees).unwrap();
        assert_eq!(s.minted, block_reward(&p, h));
        assert_eq!(s.vault_inflow, 500_000_000_000_000_001);
        assert_eq!(s.subsidy_forgone, 0);
        assert_eq!(
            settle_coinbase(&p, h, &[(addr(1), max + 1)], &fees),
            Err(CoinbaseError::Overpay)
        );
        assert_eq!(
            settle_coinbase(&p, h, &[(addr(1), COINBASE_DUST_FLOOR - 1)], &fees),
            Err(CoinbaseError::Dust)
        );
        let many = vec![(addr(2), COINBASE_DUST_FLOOR); MAX_COINBASE_OUTPUTS + 1];
        assert_eq!(
            settle_coinbase(&p, h, &many, &fees),
            Err(CoinbaseError::TooManyOutputs)
        );
        let ok = vec![(addr(2), COINBASE_DUST_FLOOR); MAX_COINBASE_OUTPUTS];
        assert!(settle_coinbase(&p, h, &ok, &fees).is_ok());
    }

    #[test]
    fn unclaimed_fees_go_to_vault_not_lost() {
        let p = ChainParams::mainnet();
        // Block 1 of the slow start: subsidy is below the dust floor.
        let fees = BlockFees {
            base_fees: 10,
            tips: 3,
        };
        let s = settle_coinbase(&p, 1, &[], &fees).unwrap();
        assert_eq!(s.minted, 0);
        assert_eq!(s.vault_inflow, 13); // 5 (vault half) + 5 (miner half) + 3 tips
        assert_eq!(s.subsidy_forgone, block_reward(&p, 1));
    }

    proptest! {
        // Conservation and supply: outputs + vault == minted + base fees + tips, supply
        // grows by `minted <= subsidy` only, and fees never change supply.
        #[test]
        fn conservation_no_rounding_leak(
            h in 0u64..20_000_000,
            base in 0u128..(1u128 << 100),
            tips in 0u128..(1u128 << 100),
            parts in proptest::collection::vec(1u128..1_000_000, 0..8),
            frac in 0u128..=1000,
        ) {
            let p = ChainParams::mainnet();
            let fees = BlockFees { base_fees: base, tips };
            let max = max_coinbase(&p, h, &fees).unwrap();
            // Claim `frac/1000` of the maximum spread over outputs (respecting dust).
            let target = max / 1000 * frac;
            let total_w: u128 = parts.iter().sum();
            let mut outs = Vec::new();
            if total_w > 0 {
                for (i, w) in parts.iter().enumerate() {
                    let v = target / total_w * w;
                    if v >= COINBASE_DUST_FLOOR {
                        outs.push((addr(i as u8), v));
                    }
                }
            }
            let s = settle_coinbase(&p, h, &outs, &fees).unwrap();
            let subsidy = block_reward(&p, h);
            prop_assert!(s.minted <= subsidy);
            prop_assert_eq!(s.minted + s.subsidy_forgone, subsidy);
            prop_assert_eq!(s.paid_to_outputs + s.vault_inflow, s.minted + base + tips);
            // Vault always gets at least its half.
            prop_assert!(s.vault_inflow >= split_base_fee(base).vault);
        }
    }
}
