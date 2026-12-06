//! Deterministic fee estimates. Everything here is a pure function of the chain
//! parameters and the head header: two nodes at the same head return byte-identical
//! answers, and there is no mempool sampling an attacker could skew.

use crate::backend::Head;
use bbc_consensus::fees::next_base_fee;
use bbc_types::params::ChainParams;
use serde::Serialize;

/// Suggested tips per gas (base units): slow / normal / fast. Fixed constants: the
/// protocol burns the base fee, so tips only order txs within a block.
pub const TIPS: [u128; 3] = [1_000_000_000, 2_000_000_000, 5_000_000_000];

/// Fee estimate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeeEstimate {
    /// Height of the head the estimate is based on.
    pub based_on_height: u64,
    /// Exact base fee per gas of the next block (decimal string).
    pub next_base_fee: String,
    /// Suggested tips (decimal strings).
    pub tip_slow: String,
    /// Suggested tips (decimal strings).
    pub tip_normal: String,
    /// Suggested tips (decimal strings).
    pub tip_fast: String,
    /// Suggested `max_fee_per_gas` = 2 x next base fee + normal tip: stays valid through
    /// about 5 consecutive full blocks (+12.5% each).
    pub max_fee_per_gas: String,
    /// If a gas limit was given: worst-case total fee = gas_limit x max_fee_per_gas.
    pub max_total_fee: Option<String>,
    /// Gas limit used for `max_total_fee`.
    pub gas_limit: Option<u64>,
}

/// Compute the estimate.
pub fn estimate(params: &ChainParams, head: &Head, gas_limit: Option<u64>) -> FeeEstimate {
    let base = next_base_fee(params, head.base_fee, head.gas_used);
    let [slow, normal, fast] = TIPS;
    let max_fee = base.saturating_mul(2).saturating_add(normal);
    FeeEstimate {
        based_on_height: head.height,
        next_base_fee: base.to_string(),
        tip_slow: slow.to_string(),
        tip_normal: normal.to_string(),
        tip_fast: fast.to_string(),
        max_fee_per_gas: max_fee.to_string(),
        max_total_fee: gas_limit.map(|g| u128::from(g).saturating_mul(max_fee).to_string()),
        gas_limit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_types::Hash32;

    #[test]
    fn deterministic_and_tracks_base_fee_rule() {
        let p = ChainParams::regtest();
        let head = Head {
            height: 9,
            id: Hash32::ZERO,
            base_fee: 8_000_000_000,
            gas_used: p.block_gas_limit,
            timestamp: 0,
        };
        let a = estimate(&p, &head, Some(21_000));
        let b = estimate(&p, &head, Some(21_000));
        assert_eq!(a, b);
        assert_eq!(a.next_base_fee, "9000000000"); // full block: +12.5%
        assert_eq!(
            a.max_fee_per_gas,
            (2 * 9_000_000_000u128 + 2_000_000_000).to_string()
        );
        assert_eq!(
            a.max_total_fee,
            Some((21_000u128 * 20_000_000_000).to_string())
        );
    }
}
