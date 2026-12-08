//! Fee-market and concentration monitor (R-FM-M1, SPEC §4.8.2, docs/TRACKS.md): the
//! testnet / beta go-no-go signals. Pure functions over block summaries and vault
//! positions so the thresholds are unit-tested; [`crate::rpc`] feeds them from the active
//! chain (`bbc_getEconomicsMonitor`). Not consensus.

use bbc_rpc::backend::{EconomicsMonitorInfo, MinerShareInfo, StakerShareInfo};
use bbc_types::{Address, Network};
use std::collections::BTreeMap;

/// Alert threshold for one address' share of effective stake or of blocks (bps).
pub const CONCENTRATION_ALERT_BPS: u64 = 2_500;
/// Majority threshold (bps).
pub const MAJORITY_BPS: u64 = 5_000;
/// A block is "full" at or above this share of its gas limit (bps).
pub const FULL_BLOCK_BPS: u64 = 9_500;
/// How many miners / stakers are listed and compared.
pub const TOP_N: usize = 10;

/// What the monitor needs from one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockSample {
    /// Height.
    pub height: u64,
    /// Gas used.
    pub gas_used: u64,
    /// Gas limit.
    pub gas_limit: u64,
    /// Base fee.
    pub base_fee: u128,
    /// Payout of the largest coinbase output (`None`: no coinbase output).
    pub miner: Option<Address>,
}

/// `num / den` in bps, saturating, 0 when `den == 0`.
fn bps(num: u128, den: u128) -> u64 {
    num.saturating_mul(10_000)
        .checked_div(den)
        .map_or(0, |v| u64::try_from(v).unwrap_or(u64::MAX))
}

#[derive(Default)]
struct MinerAcc {
    blocks: u64,
    above: u64,
    full: u64,
}

/// Build the report. `blocks` in height order; `stakes` = (address, effective stake).
pub fn report(
    blocks: &[BlockSample],
    gas_elasticity: u64,
    stakes: &[(Address, u128)],
    network: Network,
) -> EconomicsMonitorInfo {
    let mut out = EconomicsMonitorInfo::default();
    let n = u64::try_from(blocks.len()).unwrap_or(u64::MAX);
    out.blocks = n;
    out.from_height = blocks.first().map_or(0, |b| b.height);
    out.to_height = blocks.last().map_or(0, |b| b.height);
    out.base_fee_first = blocks.first().map_or(0, |b| b.base_fee).to_string();
    out.base_fee_last = blocks.last().map_or(0, |b| b.base_fee).to_string();
    let mut miners: BTreeMap<Address, MinerAcc> = BTreeMap::new();
    let mut util_sum: u128 = 0;
    for b in blocks {
        let target = b.gas_limit.checked_div(gas_elasticity).unwrap_or(0);
        let above = b.gas_used > target;
        let full = bps(u128::from(b.gas_used), u128::from(b.gas_limit)) >= FULL_BLOCK_BPS;
        util_sum =
            util_sum.saturating_add(u128::from(bps(u128::from(b.gas_used), u128::from(target))));
        out.above_target_blocks = out.above_target_blocks.saturating_add(u64::from(above));
        out.full_blocks = out.full_blocks.saturating_add(u64::from(full));
        if let Some(m) = b.miner {
            let a = miners.entry(m).or_default();
            a.blocks = a.blocks.saturating_add(1);
            a.above = a.above.saturating_add(u64::from(above));
            a.full = a.full.saturating_add(u64::from(full));
        }
    }
    out.mean_target_utilisation_bps = util_sum
        .checked_div(u128::from(n))
        .map_or(0, |v| u64::try_from(v).unwrap_or(u64::MAX));
    let mut ms: Vec<(Address, MinerAcc)> = miners.into_iter().collect();
    // Most blocks first; ties by address (deterministic).
    ms.sort_by(|a, b| b.1.blocks.cmp(&a.1.blocks).then(a.0.cmp(&b.0)));
    let max_full = ms.iter().map(|m| m.1.full).max().unwrap_or(0);
    let max_above = ms.iter().map(|m| m.1.above).max().unwrap_or(0);
    let top_miner_bps = ms
        .first()
        .map_or(0, |m| bps(u128::from(m.1.blocks), u128::from(n)));
    let top_miners: Vec<Address> = ms.iter().take(TOP_N).map(|m| m.0).collect();
    out.miners = ms
        .into_iter()
        .take(TOP_N)
        .map(|(a, m)| MinerShareInfo {
            address: a.encode(network),
            blocks: m.blocks,
            share_bps: bps(u128::from(m.blocks), u128::from(n)),
            above_target_blocks: m.above,
            full_blocks: m.full,
        })
        .collect();

    let mut st: Vec<(Address, u128)> = stakes.iter().copied().filter(|s| s.1 > 0).collect();
    st.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let total = st.iter().fold(0u128, |a, s| a.saturating_add(s.1));
    let top = |k: usize| st.iter().take(k).fold(0u128, |a, s| a.saturating_add(s.1));
    out.stake_total_effective = total.to_string();
    out.stakers = u64::try_from(st.len()).unwrap_or(u64::MAX);
    out.stake_top1_bps = bps(top(1), total);
    out.stake_top5_bps = bps(top(5), total);
    out.stake_top10_bps = bps(top(TOP_N), total);
    out.top_stakers = st
        .iter()
        .take(TOP_N)
        .map(|(a, v)| StakerShareInfo {
            address: a.encode(network),
            effective: v.to_string(),
            share_bps: bps(*v, total),
        })
        .collect();
    out.miner_staker_overlap = st
        .iter()
        .take(TOP_N)
        .filter(|s| top_miners.contains(&s.0))
        .map(|s| s.0.encode(network))
        .collect();

    let mut alerts = Vec::new();
    if out.stake_top1_bps > CONCENTRATION_ALERT_BPS {
        alerts.push("stake_top1_over_25pct");
    }
    if top_miner_bps > MAJORITY_BPS {
        alerts.push("miner_over_50pct");
    } else if top_miner_bps > CONCENTRATION_ALERT_BPS {
        alerts.push("miner_over_25pct");
    }
    // One miner fills most full blocks (needs at least 10% of the window to be full).
    if bps(u128::from(out.full_blocks), u128::from(n)) >= 1_000
        && bps(u128::from(max_full), u128::from(out.full_blocks)) > MAJORITY_BPS
    {
        alerts.push("full_blocks_one_miner");
    }
    // Sustained base-fee growth with blocks mostly above target, mostly from one miner.
    let base_fee_rising = blocks
        .first()
        .zip(blocks.last())
        .is_some_and(|(f, l)| l.base_fee > f.base_fee);
    if base_fee_rising
        && bps(u128::from(out.above_target_blocks), u128::from(n)) > MAJORITY_BPS
        && bps(u128::from(max_above), u128::from(out.above_target_blocks)) > MAJORITY_BPS
    {
        alerts.push("base_fee_pressure_one_miner");
    }
    if !out.miner_staker_overlap.is_empty() {
        alerts.push("miner_staker_overlap");
    }
    out.alerts = alerts.into_iter().map(str::to_string).collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(n: u8) -> Address {
        Address([n; 32])
    }

    fn blk(h: u64, used: u64, fee: u128, m: u8) -> BlockSample {
        BlockSample {
            height: h,
            gas_used: used,
            gas_limit: 1_000,
            base_fee: fee,
            miner: Some(a(m)),
        }
    }

    #[test]
    fn quiet_decentralised_network_has_no_alerts() {
        let blocks: Vec<_> = (1..=100).map(|h| blk(h, 100, 7, (h % 5) as u8)).collect();
        let stakes: Vec<_> = (10..30).map(|i| (a(i), 1_000u128)).collect();
        let r = report(&blocks, 2, &stakes, Network::Regtest);
        assert!(r.alerts.is_empty(), "{:?}", r.alerts);
        assert_eq!((r.blocks, r.from_height, r.to_height), (100, 1, 100));
        assert_eq!(r.miners.len(), 5);
        assert_eq!(r.miners[0].share_bps, 2_000);
        assert_eq!(r.mean_target_utilisation_bps, 2_000);
        assert_eq!(
            (r.stake_top1_bps, r.stake_top5_bps, r.stake_top10_bps),
            (500, 2_500, 5_000)
        );
        assert_eq!(r.stakers, 20);
        assert_eq!(r.top_stakers.len(), TOP_N);
    }

    #[test]
    fn concentration_and_fee_pressure_alert() {
        // Miner 1 mines 60% and fills its blocks; base fee rises.
        let blocks: Vec<_> = (1..=100u64)
            .map(|h| {
                if h % 5 < 3 {
                    blk(h, 1_000, u128::from(h), 1)
                } else {
                    blk(h, 100, u128::from(h), 2)
                }
            })
            .collect();
        // Miner 1 is also the largest staker, with 40%.
        let stakes = vec![(a(1), 400u128), (a(3), 300), (a(4), 300), (a(5), 0)];
        let r = report(&blocks, 2, &stakes, Network::Regtest);
        for want in [
            "stake_top1_over_25pct",
            "miner_over_50pct",
            "full_blocks_one_miner",
            "base_fee_pressure_one_miner",
            "miner_staker_overlap",
        ] {
            assert!(r.alerts.iter().any(|x| x == want), "{want}: {:?}", r.alerts);
        }
        assert!(!r.alerts.iter().any(|x| x == "miner_over_25pct"));
        assert_eq!(r.stakers, 3, "zero stakes are not counted");
        assert_eq!(r.full_blocks, 60);
        assert_eq!(r.above_target_blocks, 60);
        assert_eq!(r.miners[0].full_blocks, 60);
        assert_eq!(r.stake_top1_bps, 4_000);
        assert_eq!(r.miner_staker_overlap, vec![a(1).encode(Network::Regtest)]);
    }

    #[test]
    fn empty_inputs_do_not_divide_by_zero() {
        let r = report(&[], 0, &[], Network::Testnet);
        assert_eq!(r.blocks, 0);
        assert!(r.alerts.is_empty());
        let r = report(&[blk(1, 5, 1, 1)], 0, &[], Network::Testnet);
        assert_eq!(r.mean_target_utilisation_bps, 0);
        // A single miner of a 1-block window is a majority: flagged.
        assert_eq!(r.alerts, vec!["miner_over_50pct".to_string()]);
    }
}
