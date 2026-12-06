//! Coinbase and block fee accounting (pure, no state access).
//!
//! Money flows in one block (SPEC.md §4.8, R-FE-M2 decided 2026-12-06):
//! * **Subsidy** (`block_reward`): the only way new BBC is created.
//! * **Base fees** (`Σ gas_used · base_fee`): paid by senders and split **per
//!   transaction**: `floor(fee_i / 2)` is the *miner half*, the remainder the *vault half*.
//!   The vault half goes to the native holder-staking vault ([`crate::vault`]). The miner
//!   half goes into the keyless protocol **miner pool** ([`crate::miner_pool`]), not to the
//!   block's own miner. Nothing is burned.
//! * **Pool release**: each block's miner may claim `release = floor(pool_before / K)` of
//!   the pool (`K` = `pool_release_blocks` = 2,880; the whole pool when it holds fewer than
//!   `K` base units). `pool_before` is the parent state's pool balance; the block's own
//!   miner half is added only after the release is computed, so no block ever pays its
//!   own base fee back to its miner.
//! * **Tips**: 100% to the block's miner.
//!
//! The miner may claim *less* than its maximum (for example when the dust floor makes an
//! exact split impossible). Claim order is tips, then pool release, then subsidy. Unclaimed
//! **tips** go to the vault, an unclaimed **release** stays in the pool, and unclaimed
//! **subsidy** is simply not minted. Hence, per block:
//!
//! * `paid + vault_inflow + pool_after == minted + base_fees + tips + pool_before`, and
//! * `supply_after - supply_before == minted <= subsidy` (fees never change supply).

use crate::emission::block_reward;
use crate::fees::split_base_fee;
use crate::miner_pool::{is_reserved_address, pool_release};
use bbc_types::params::ChainParams;
use bbc_types::{Address, BASE_UNITS_PER_BBC};

/// Most outputs one coinbase may have (decentralised-pool payouts, SPEC §9.3).
pub const MAX_COINBASE_OUTPUTS: usize = 1_024;
/// Smallest coinbase output: 0.0001 BBC.
pub const COINBASE_DUST_FLOOR: u128 = BASE_UNITS_PER_BBC / 10_000;

/// Fees collected by the block's transactions, accumulated **per transaction** by
/// execution (T4) with [`BlockFees::add_tx`]. Fields are private so the miner half is
/// always `Σ floor(fee_i / 2)` (per-tx rounding, R-81-L1) and can never exceed the split.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockFees {
    base_fees: u128,
    miner_half: u128,
    tips: u128,
}

impl BlockFees {
    /// No fees.
    pub const ZERO: BlockFees = BlockFees {
        base_fees: 0,
        miner_half: 0,
        tips: 0,
    };

    /// Add one transaction: its base fee (`gas_used · base_fee`) is split with
    /// [`split_base_fee`] (miner half rounded down), and its tip is added. `None` on
    /// overflow (impossible with a capped supply; consensus rejects the block).
    #[must_use = "an overflow must reject the block"]
    pub fn add_tx(&mut self, base_fee: u128, tip: u128) -> Option<()> {
        let split = split_base_fee(base_fee);
        let base_fees = self.base_fees.checked_add(base_fee)?;
        let miner_half = self.miner_half.checked_add(split.miner)?;
        let tips = self.tips.checked_add(tip)?;
        *self = BlockFees {
            base_fees,
            miner_half,
            tips,
        };
        Some(())
    }

    /// Fees of a block from its per-tx `(base_fee, tip)` pairs.
    pub fn from_txs(txs: impl IntoIterator<Item = (u128, u128)>) -> Option<BlockFees> {
        let mut f = BlockFees::ZERO;
        for (b, t) in txs {
            f.add_tx(b, t)?;
        }
        Some(f)
    }

    /// `Σ gas_used_i · base_fee`.
    pub const fn base_fees(&self) -> u128 {
        self.base_fees
    }
    /// `Σ floor(fee_i / 2)`: the miner half, credited to the miner pool.
    pub const fn miner_half(&self) -> u128 {
        self.miner_half
    }
    /// `base_fees - miner_half`: the vault half (`>= base_fees / 2`).
    pub const fn vault_half(&self) -> u128 {
        // miner_half <= base_fees by construction (each split.miner <= fee_i).
        self.base_fees.saturating_sub(self.miner_half)
    }
    /// `Σ gas_used_i · effective_tip_i`.
    pub const fn tips(&self) -> u128 {
        self.tips
    }
}

/// Result of a valid coinbase: what was minted and where every unit went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoinbaseSettlement {
    /// New BBC created by this block (`<= subsidy`).
    pub minted: u128,
    /// Total of all coinbase outputs.
    pub paid_to_outputs: u128,
    /// Credited to the staking vault (its base-fee half plus any unclaimed tips).
    pub vault_inflow: u128,
    /// Subsidy the miner did not claim (never minted).
    pub subsidy_forgone: u128,
    /// Miner-pool balance in the parent state.
    pub pool_before: u128,
    /// Release this block was entitled to (`pool_release(pool_before, K)`).
    pub pool_release: u128,
    /// Part of the release actually paid to coinbase outputs (`<= pool_release`).
    pub pool_released: u128,
    /// This block's miner half, credited to the pool after the release.
    pub pool_inflow: u128,
    /// Miner-pool balance in this block's post-state.
    pub pool_after: u128,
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
    /// An output pays a protocol-reserved keyless address (the miner pool).
    #[error("coinbase pays a reserved protocol address")]
    ReservedOutput,
    /// Outputs exceed subsidy + pool release + tips.
    #[error("coinbase pays more than allowed")]
    Overpay,
    /// Pool settled for a height other than parent height + 1 (consecutive-height guard).
    #[error("miner pool settled out of order: expected height {expected}, got {got}")]
    HeightMismatch {
        /// Height the pool state expects next.
        expected: u64,
        /// Height that was supplied.
        got: u64,
    },
    /// A stored miner-pool record failed validation (wrong length, or
    /// `balance != total_in - total_released`). Fail closed (T4-4).
    #[error("invalid stored miner-pool state")]
    BadState,
    /// Impossible parameters (`pool_release_blocks == 0`).
    #[error("bad chain parameters")]
    BadParams,
    /// Arithmetic overflow (impossible with valid fee totals; fail closed).
    #[error("coinbase arithmetic overflow")]
    Overflow,
}

/// Maximum the coinbase may pay at `height` given the parent state's pool balance:
/// `subsidy + release + tips`. The block's own base fee is not part of it.
pub fn max_coinbase(
    params: &ChainParams,
    height: u64,
    fees: &BlockFees,
    pool_before: u128,
) -> Option<u128> {
    block_reward(params, height)
        .checked_add(pool_release(pool_before, params.pool_release_blocks)?)?
        .checked_add(fees.tips())
}

/// Validate coinbase outputs and settle the block's money flows. `pool_before` must be
/// the miner-pool balance of the **parent** state; prefer
/// [`crate::miner_pool::MinerPool::settle`], which also enforces the consecutive-height
/// guard and returns the child pool state.
///
/// Crate-private (T4-5, head of security review of 5af7a67): it bypasses the
/// consecutive-height guard, so the runtime can only settle through `MinerPool::settle`.
pub(crate) fn settle_coinbase(
    params: &ChainParams,
    height: u64,
    outputs: &[(Address, u128)],
    fees: &BlockFees,
    pool_before: u128,
) -> Result<CoinbaseSettlement, CoinbaseError> {
    if outputs.len() > MAX_COINBASE_OUTPUTS {
        return Err(CoinbaseError::TooManyOutputs);
    }
    let mut paid: u128 = 0;
    for (a, v) in outputs {
        if *v < COINBASE_DUST_FLOOR {
            return Err(CoinbaseError::Dust);
        }
        if is_reserved_address(a) {
            return Err(CoinbaseError::ReservedOutput);
        }
        paid = paid.checked_add(*v).ok_or(CoinbaseError::Overflow)?;
    }
    let subsidy = block_reward(params, height);
    // Release from the PARENT balance, before this block's own miner half is added.
    let release =
        pool_release(pool_before, params.pool_release_blocks).ok_or(CoinbaseError::BadParams)?;
    let max = subsidy
        .checked_add(release)
        .and_then(|m| m.checked_add(fees.tips()))
        .ok_or(CoinbaseError::Overflow)?;
    if paid > max {
        return Err(CoinbaseError::Overpay);
    }
    // Claim order: tips, then release, then subsidy.
    let tips_paid = paid.min(fees.tips());
    let rest = paid.saturating_sub(tips_paid);
    let pool_released = rest.min(release);
    let minted = rest.saturating_sub(pool_released);
    let subsidy_forgone = subsidy.saturating_sub(minted);
    let tips_unclaimed = fees.tips().saturating_sub(tips_paid);
    let vault_inflow = fees
        .vault_half()
        .checked_add(tips_unclaimed)
        .ok_or(CoinbaseError::Overflow)?;
    let pool_inflow = fees.miner_half();
    let pool_after = pool_before
        .checked_sub(pool_released)
        .and_then(|p| p.checked_add(pool_inflow))
        .ok_or(CoinbaseError::Overflow)?;
    Ok(CoinbaseSettlement {
        minted,
        paid_to_outputs: paid,
        vault_inflow,
        subsidy_forgone,
        pool_before,
        pool_release: release,
        pool_released,
        pool_inflow,
        pool_after,
    })
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::manual_checked_ops)]
mod tests {
    use super::*;
    use crate::miner_pool::miner_pool_address;
    use proptest::prelude::*;

    fn addr(i: u8) -> Address {
        Address([i; 32])
    }

    fn one_tx(base: u128, tips: u128) -> BlockFees {
        BlockFees::from_txs([(base, tips)]).unwrap()
    }

    #[test]
    fn full_claim_and_limits() {
        let p = ChainParams::mainnet();
        let h = 100_000;
        let fees = one_tx(1_000_000_000_000_000_001, 5 * COINBASE_DUST_FLOOR);
        let pool = 2_880 * COINBASE_DUST_FLOOR * 7 + 5;
        let release = pool / 2_880;
        let max = max_coinbase(&p, h, &fees, pool).unwrap();
        assert_eq!(max, block_reward(&p, h) + release + fees.tips());
        let s = settle_coinbase(&p, h, &[(addr(1), max)], &fees, pool).unwrap();
        assert_eq!(s.minted, block_reward(&p, h));
        assert_eq!(s.vault_inflow, 500_000_000_000_000_001);
        assert_eq!(s.pool_released, release);
        assert_eq!(s.pool_inflow, 500_000_000_000_000_000);
        assert_eq!(s.pool_after, pool - release + 500_000_000_000_000_000);
        assert_eq!(s.subsidy_forgone, 0);
        assert_eq!(
            settle_coinbase(&p, h, &[(addr(1), max + 1)], &fees, pool),
            Err(CoinbaseError::Overpay)
        );
        assert_eq!(
            settle_coinbase(&p, h, &[(addr(1), COINBASE_DUST_FLOOR - 1)], &fees, pool),
            Err(CoinbaseError::Dust)
        );
        let many = vec![(addr(2), COINBASE_DUST_FLOOR); MAX_COINBASE_OUTPUTS + 1];
        assert_eq!(
            settle_coinbase(&p, h, &many, &fees, pool),
            Err(CoinbaseError::TooManyOutputs)
        );
        let ok = vec![(addr(2), COINBASE_DUST_FLOOR); MAX_COINBASE_OUTPUTS];
        assert!(settle_coinbase(&p, h, &ok, &fees, pool).is_ok());
    }

    #[test]
    fn own_base_fee_is_never_claimable_in_its_block() {
        let p = ChainParams::mainnet();
        let h = 100_000;
        // Empty pool, huge own base fee: the cap is subsidy + tips only.
        let fees = one_tx(10u128.pow(24), 0);
        let max = max_coinbase(&p, h, &fees, 0).unwrap();
        assert_eq!(max, block_reward(&p, h));
        assert_eq!(
            settle_coinbase(&p, h, &[(addr(1), max + COINBASE_DUST_FLOOR)], &fees, 0),
            Err(CoinbaseError::Overpay)
        );
        let s = settle_coinbase(&p, h, &[(addr(1), max)], &fees, 0).unwrap();
        assert_eq!(s.pool_after, 10u128.pow(24) / 2);
    }

    #[test]
    fn coinbase_cannot_pay_the_pool_address() {
        let p = ChainParams::mainnet();
        let fees = BlockFees::ZERO;
        assert_eq!(
            settle_coinbase(
                &p,
                100_000,
                &[(miner_pool_address(), COINBASE_DUST_FLOOR)],
                &fees,
                0
            ),
            Err(CoinbaseError::ReservedOutput)
        );
    }

    #[test]
    fn unclaimed_tips_go_to_vault_unclaimed_release_stays_in_pool() {
        let p = ChainParams::mainnet();
        // Block 1 of the slow start: subsidy is below the dust floor.
        let fees = one_tx(10, 3);
        let pool = 2_879; // < K: whole pool is releasable
        let s = settle_coinbase(&p, 1, &[], &fees, pool).unwrap();
        assert_eq!(s.minted, 0);
        assert_eq!(s.pool_release, 2_879);
        assert_eq!(s.pool_released, 0);
        assert_eq!(s.vault_inflow, 5 + 3); // vault half + unclaimed tips
        assert_eq!(s.pool_after, 2_879 + 5); // release kept, own miner half added
        assert_eq!(s.subsidy_forgone, block_reward(&p, 1));
    }

    #[test]
    fn per_tx_rounding_miner_half_down() {
        // Three odd fees: per-tx floor gives 1+2+3 = 6, a per-block floor would give 7.
        let f = BlockFees::from_txs([(3, 0), (5, 0), (7, 0)]).unwrap();
        assert_eq!(f.base_fees(), 15);
        assert_eq!(f.miner_half(), 6);
        assert_eq!(f.vault_half(), 9);
        assert_eq!(BlockFees::from_txs([(u128::MAX, 0), (1, 0)]), None);
    }

    proptest! {
        // Per block: outputs + vault + pool_after == minted + base + tips + pool_before;
        // supply grows by `minted <= subsidy` only; release <= pool_before; the vault
        // always gets at least its half; the release does not depend on this block's fees.
        #[test]
        fn conservation_no_rounding_leak(
            h in 0u64..20_000_000,
            txs in proptest::collection::vec((0u128..(1u128 << 96), 0u128..(1u128 << 90)), 0..16),
            pool in 0u128..(1u128 << 100),
            parts in proptest::collection::vec(1u128..1_000_000, 0..8),
            frac in 0u128..=1000,
        ) {
            let p = ChainParams::mainnet();
            let fees = BlockFees::from_txs(txs.iter().copied()).unwrap();
            let base: u128 = txs.iter().map(|t| t.0).sum();
            let tips: u128 = txs.iter().map(|t| t.1).sum();
            let per_tx_half: u128 = txs.iter().map(|t| t.0 / 2).sum();
            prop_assert_eq!(fees.miner_half(), per_tx_half);
            prop_assert!(fees.miner_half() <= base / 2);
            let max = max_coinbase(&p, h, &fees, pool).unwrap();
            prop_assert_eq!(max, max_coinbase(&p, h, &BlockFees::from_txs([(0, tips)]).unwrap(), pool).unwrap());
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
            let s = settle_coinbase(&p, h, &outs, &fees, pool).unwrap();
            let subsidy = block_reward(&p, h);
            prop_assert!(s.minted <= subsidy);
            prop_assert_eq!(s.minted + s.subsidy_forgone, subsidy);
            prop_assert!(s.pool_released <= s.pool_release);
            prop_assert!(s.pool_release <= pool);
            prop_assert_eq!(
                s.paid_to_outputs + s.vault_inflow + s.pool_after,
                s.minted + base + tips + pool
            );
            prop_assert!(s.vault_inflow >= split_base_fee(base).vault);
            prop_assert_eq!(s.pool_inflow, per_tx_half);
        }
    }
}
