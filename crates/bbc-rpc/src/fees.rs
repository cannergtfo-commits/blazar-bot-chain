//! Deterministic fee estimates and the no-burn base-fee split.
//!
//! Everything in [`estimate`] is a pure function of the chain parameters and the head
//! header: two nodes at the same head return byte-identical answers, and there is no
//! mempool sampling an attacker could skew.
//!
//! Of each transaction's base fee (`gas_used × base_fee`), half (rounded down) is the
//! miner half and the remainder goes to the protocol-native holder staking vault. The
//! miner half is credited to the keyless protocol miner pool and released to miners over
//! ~2,880 blocks (`floor(pool / 2880)` per block, R-FE-M2), not to the miner of the
//! block that includes the tx. Tips go 100% to that block's miner. Nothing is burned.
//! The canonical JSON field is `base_fee_to_miner_pool`. `base_fee_to_miner` is kept as a
//! deprecated serialized alias (same value, one release; R-FM-L1).

use crate::backend::Head;
use bbc_consensus::fees::next_base_fee;
use bbc_types::params::ChainParams;
use serde::Serialize;

/// Suggested tips per gas (base units): slow / normal / fast. Fixed constants: tips
/// only order txs within a block (the base fee is deterministic and not burned).
pub const TIPS: [u128; 3] = [1_000_000_000, 2_000_000_000, 5_000_000_000];

/// Miner share of every base fee (paid via the miner pool), as a fraction `NUM/DEN`.
/// Matches `bbc_consensus::fees::{BASE_FEE_MINER_NUM, BASE_FEE_MINER_DEN}` on
/// `wave1-crypto-consensus`.
pub const BASE_FEE_MINER_NUM: u128 = 1;
/// Denominator of [`BASE_FEE_MINER_NUM`].
pub const BASE_FEE_MINER_DEN: u128 = 2;

/// Whether the node's blocks actually pay the base fee out as the miner/vault split these
/// fields describe. **`false` until T4** (block assembly and state execution wire the split
/// per transaction): until then the figures are the *specified* disposition, a preview, not
/// a ledger. Surfaced to agents as `fee_split_live` on receipts, simulations and estimates
/// so nothing treats a preview number as settled.
///
/// TODO(T4): when `bbc_consensus::fees` (wave1-crypto-consensus) is merged, make
/// [`split_base_fee`] a direct call to its `split_base_fee` and drop the local mirror;
/// T4 splits **per tx**, so rounding is `floor(fee_i/2)` per transaction (not per block sum),
/// and the receipts must then be produced by the executor, at which point flip this to
/// `true`.
pub const FEE_SPLIT_LIVE: bool = false;

/// How a base-fee total is divided. `miner + vault == total` always.
///
/// Field names and rounding match `bbc_consensus::fees::BaseFeeSplit` on
/// `wave1-crypto-consensus` (this branch's `bbc-consensus` does not yet export it;
/// after merge, [`split_base_fee`] should become a direct call to that function).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseFeeSplit {
    /// Miner share, rounded **down**.
    pub miner: u128,
    /// Vault share: exactly the remainder, so no unit is ever lost or created.
    pub vault: u128,
}

/// Split `gas_used × base_fee` (one tx or a block sum). Miner half is rounded down
/// and the vault takes the remainder, so `miner + vault == total` with no rounding leak.
pub fn split_base_fee(total: u128) -> BaseFeeSplit {
    let miner = mul_div_floor(total, BASE_FEE_MINER_NUM, BASE_FEE_MINER_DEN);
    BaseFeeSplit {
        miner,
        vault: total.saturating_sub(miner),
    }
}

/// `floor(a * num / den)` for `num <= den`, without overflow.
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

/// JSON-facing fee disposition for one transaction (decimal strings, base units).
/// Flattened onto receipts, simulations and (when a gas limit is given) fee estimates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TxFees {
    /// Miner share of the base fee (`floor(base_fee_total / 2)`), credited to the miner
    /// pool and released to miners over ~2,880 blocks (not to this block's miner at once).
    pub base_fee_to_miner_pool: String,
    /// Deprecated serialized alias of [`Self::base_fee_to_miner_pool`] for one release
    /// (R-FM-L1). Always the same value; agents should read the new name.
    pub base_fee_to_miner: String,
    /// Vault share of the base fee (the remainder).
    /// `base_fee_to_miner_pool + base_fee_to_vault` equals the base fee total.
    pub base_fee_to_vault: String,
    /// Tip paid to the miner (100% of the effective tip).
    pub tip_to_miner: String,
    /// `false` until T4: the split above is the specified disposition, not yet settled by
    /// block execution (see [`FEE_SPLIT_LIVE`]).
    pub fee_split_live: bool,
}

impl TxFees {
    /// Split `base_fee_total` and attach `tip`.
    pub fn new(base_fee_total: u128, tip: u128) -> Self {
        let s = split_base_fee(base_fee_total);
        let miner = s.miner.to_string();
        TxFees {
            base_fee_to_miner_pool: miner.clone(),
            base_fee_to_miner: miner,
            base_fee_to_vault: s.vault.to_string(),
            tip_to_miner: tip.to_string(),
            fee_split_live: FEE_SPLIT_LIVE,
        }
    }

    /// Exactly what the executor moved for one transaction (receipt fields are copied,
    /// not recomputed, so the API can never disagree with the state deltas).
    pub fn from_receipt(r: &bbc_runtime::Receipt) -> Self {
        let miner = r.base_fee_to_miner_pool.to_string();
        TxFees {
            base_fee_to_miner_pool: miner.clone(),
            base_fee_to_miner: miner,
            base_fee_to_vault: r.base_fee_to_vault.to_string(),
            tip_to_miner: r.tip.to_string(),
            fee_split_live: FEE_SPLIT_LIVE,
        }
    }

    /// Zero fees (invalid / failed simulation).
    pub fn zero() -> Self {
        Self::new(0, 0)
    }
}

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
    /// Gas limit used for `max_total_fee` and the split totals below.
    pub gas_limit: Option<u64>,
    /// Miner-pool share of `gas_limit × next_base_fee` (absent if no gas limit was given).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_fee_to_miner_pool: Option<String>,
    /// Deprecated serialized alias of [`Self::base_fee_to_miner_pool`] for one release
    /// (R-FM-L1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_fee_to_miner: Option<String>,
    /// Vault share of `gas_limit × next_base_fee`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_fee_to_vault: Option<String>,
    /// Suggested normal tip total (`gas_limit × tip_normal`), paid 100% to the miner.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tip_to_miner: Option<String>,
    /// `false` until T4 (see [`FEE_SPLIT_LIVE`]): the split fields are a preview.
    pub fee_split_live: bool,
}

/// Compute the estimate.
pub fn estimate(params: &ChainParams, head: &Head, gas_limit: Option<u64>) -> FeeEstimate {
    let base = next_base_fee(params, head.base_fee, head.gas_used);
    let [slow, normal, fast] = TIPS;
    let max_fee = base.saturating_mul(2).saturating_add(normal);
    let split = gas_limit.map(|g| {
        let fees = TxFees::new(
            u128::from(g).saturating_mul(base),
            u128::from(g).saturating_mul(normal),
        );
        (
            fees.base_fee_to_miner_pool,
            fees.base_fee_to_vault,
            fees.tip_to_miner,
        )
    });
    FeeEstimate {
        based_on_height: head.height,
        next_base_fee: base.to_string(),
        tip_slow: slow.to_string(),
        tip_normal: normal.to_string(),
        tip_fast: fast.to_string(),
        max_fee_per_gas: max_fee.to_string(),
        max_total_fee: gas_limit.map(|g| u128::from(g).saturating_mul(max_fee).to_string()),
        gas_limit,
        base_fee_to_miner_pool: split.as_ref().map(|s| s.0.clone()),
        base_fee_to_miner: split.as_ref().map(|s| s.0.clone()),
        base_fee_to_vault: split.as_ref().map(|s| s.1.clone()),
        tip_to_miner: split.as_ref().map(|s| s.2.clone()),
        fee_split_live: FEE_SPLIT_LIVE,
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
        let base_total = 21_000u128 * 9_000_000_000;
        let s = split_base_fee(base_total);
        assert_eq!(s.miner.checked_add(s.vault), Some(base_total));
        assert_eq!(
            a.base_fee_to_miner_pool.as_deref(),
            Some(s.miner.to_string().as_str())
        );
        assert_eq!(a.base_fee_to_miner, a.base_fee_to_miner_pool);
        assert_eq!(
            a.base_fee_to_vault.as_deref(),
            Some(s.vault.to_string().as_str())
        );
        assert_eq!(
            a.tip_to_miner.as_deref(),
            Some((21_000u128 * 2_000_000_000).to_string().as_str())
        );
        let no_g = estimate(&p, &head, None);
        assert!(
            no_g.base_fee_to_miner_pool.is_none()
                && no_g.base_fee_to_miner.is_none()
                && no_g.tip_to_miner.is_none()
        );
    }

    #[test]
    fn serializes_canonical_pool_field_and_deprecated_alias() {
        let fees = TxFees::new(7, 3);
        let v = serde_json::to_value(&fees).unwrap();
        assert_eq!(v["base_fee_to_miner_pool"], "3");
        assert_eq!(v["base_fee_to_miner"], "3");
        assert_eq!(v["base_fee_to_vault"], "4");
        assert!(v.get("fee_split_live") == Some(&serde_json::json!(false)));
        let est = estimate(
            &ChainParams::regtest(),
            &Head {
                height: 1,
                id: Hash32::ZERO,
                base_fee: 8_000_000_000,
                gas_used: 0,
                timestamp: 0,
            },
            Some(21_000),
        );
        let ev = serde_json::to_value(&est).unwrap();
        assert_eq!(ev["base_fee_to_miner_pool"], ev["base_fee_to_miner"]);
        assert!(ev["base_fee_to_miner_pool"].is_string());
    }

    #[test]
    fn split_matches_consensus_vectors() {
        // Vectors from wave1-crypto-consensus `bbc_consensus::fees` tests.
        assert_eq!(split_base_fee(0), BaseFeeSplit { miner: 0, vault: 0 });
        assert_eq!(split_base_fee(1), BaseFeeSplit { miner: 0, vault: 1 });
        assert_eq!(split_base_fee(7), BaseFeeSplit { miner: 3, vault: 4 });
        let m = split_base_fee(u128::MAX);
        assert_eq!(m.miner, u128::MAX / 2);
        assert_eq!(m.miner + m.vault, u128::MAX);
        assert!(m.miner <= m.vault && m.vault - m.miner <= 1);
    }
}
