//! EIP-1559-style base fee plus miner tip. Nothing is burned: the base fee is split
//! between the miner pool and the holder vault ([`split_base_fee`], SPEC §4.8).
//!
//! The next base fee depends only on the parent header, so wallets and bots can compute
//! the exact minimum fee for the next block with no guessing (`bbc_estimateFee`).

use bbc_types::params::ChainParams;

/// **Consensus entry point.** Base fee for the child of a block with `parent_base_fee`
/// and `parent_gas_used`, or `None` on impossible parameters (zero gas target or change
/// denominator) or overflow. Consensus rejects the header on `None` (security review
/// R27-L2) instead of silently keeping the parent's fee. Never below `min_base_fee`.
pub fn try_next_base_fee(
    params: &ChainParams,
    parent_base_fee: u128,
    parent_gas_used: u64,
) -> Option<u128> {
    compute(params, parent_base_fee, parent_gas_used).map(|f| f.max(params.min_base_fee))
}

/// Convenience wrapper for wallets and tools: [`try_next_base_fee`], falling back to
/// `u128::MAX` (a fee nobody can pay, so a block built on it is invalid anyway) rather
/// than to the parent's fee. Consensus code must call [`try_next_base_fee`].
pub fn next_base_fee(params: &ChainParams, parent_base_fee: u128, parent_gas_used: u64) -> u128 {
    try_next_base_fee(params, parent_base_fee, parent_gas_used).unwrap_or(u128::MAX)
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
        base.checked_add(delta)
    } else {
        let delta = base
            .checked_mul(target.checked_sub(used)?)?
            .checked_div(target)?
            .checked_div(denom)?;
        Some(base.saturating_sub(delta))
    }
}

/// Miner share of every base fee, as a fraction `NUM/DEN`. It is credited to the keyless
/// miner smoothing pool and released to miners over ~2,880 blocks
/// ([`crate::miner_pool`], R-FE-M2). The rest goes to the native holder-staking vault. **Nothing is burned** (owner decision,
/// 2026-12-06; SPEC.md §4.8).
pub const BASE_FEE_MINER_NUM: u128 = 1;
/// Denominator of [`BASE_FEE_MINER_NUM`].
pub const BASE_FEE_MINER_DEN: u128 = 2;

/// How a block's total base fee is divided. `miner + vault == total` always.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseFeeSplit {
    /// Miner share, rounded **down**.
    pub miner: u128,
    /// Vault share: exactly the remainder, so no unit is ever lost or created.
    pub vault: u128,
}

/// Split one transaction's base fee (`gas_used * base_fee`; consensus splits per tx via
/// [`crate::coinbase::BlockFees::add_tx`]). The miner half is rounded
/// down and the vault takes the remainder, so `miner + vault == total` with no rounding leak.
pub fn split_base_fee(total: u128) -> BaseFeeSplit {
    // total * 1 / 2 cannot overflow; generic NUM/DEN uses a 256-bit-safe path.
    let miner = mul_div_floor(total, BASE_FEE_MINER_NUM, BASE_FEE_MINER_DEN);
    BaseFeeSplit {
        miner,
        vault: total.saturating_sub(miner),
    }
}

/// `floor(a * num / den)` for `num <= den`, without overflow: `a = q*den + r`, so
/// `a*num/den = q*num + r*num/den` and `r*num < den*num` fits whenever `den*num` fits.
fn mul_div_floor(a: u128, num: u128, den: u128) -> u128 {
    if den == 0 || num > den {
        return 0;
    }
    let (Some(q), Some(r)) = (a.checked_div(den), a.checked_rem(den)) else {
        return 0;
    };
    let frac = r.saturating_mul(num).checked_div(den).unwrap_or(0);
    q.saturating_mul(num).saturating_add(frac)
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
    fn split_examples() {
        assert_eq!(split_base_fee(0), BaseFeeSplit { miner: 0, vault: 0 });
        assert_eq!(split_base_fee(1), BaseFeeSplit { miner: 0, vault: 1 });
        assert_eq!(split_base_fee(7), BaseFeeSplit { miner: 3, vault: 4 });
        let m = split_base_fee(u128::MAX);
        assert_eq!(m.miner, u128::MAX / 2);
        assert_eq!(m.miner + m.vault, u128::MAX);
    }

    proptest::proptest! {
        // Miner half + vault half == base fee exactly; miner never gets more than half.
        #[test]
        fn split_is_exact_and_rounds_miner_down(t in proptest::num::u128::ANY) {
            let s = split_base_fee(t);
            proptest::prop_assert_eq!(s.miner.checked_add(s.vault), Some(t));
            proptest::prop_assert!(s.miner <= s.vault);
            proptest::prop_assert!(s.vault - s.miner <= 1);
        }
    }

    #[test]
    fn tip_math() {
        assert_eq!(effective_tip(10, 9, 5), None);
        assert_eq!(effective_tip(10, 12, 5), Some(2));
        assert_eq!(effective_tip(10, 20, 5), Some(5));
    }
}
